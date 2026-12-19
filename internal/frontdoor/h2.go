package frontdoor

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	cases "web-edge-agent/internal/case"
)

// HTTP/2 (section 6.5). A stream is one request: its fields are decoded
// once, checked by the same code that checks an HTTP/1 request, matched and
// capped the same way, and forwarded to the web server as a new HTTP/1.1
// request. Nothing of the client's framing or compression reaches the web
// server.
//
// Fixed limits. A header block is at most maxHeaderBytes on the wire and
// decoded; the client's compression table is at most hpackTableSize; a
// stream holds at most h2StreamWindow of unread body and a connection
// h2ConnWindow; concurrent streams are capped by the pack's h2-streams
// value, and a slot is given back only when the request's work has ended,
// so a client that opens and resets streams cannot run more work than the
// cap. One source's streams on all its connections, and all sources'
// streams, have caps of their own. A stream whose body has not begun has no
// goroutine and no buffers, and a body must keep a minimum rate. Frames
// that cost the front door work and carry nothing are counted against a
// budget, WINDOW_UPDATE frames that give credit no send used among them.

const (
	h2IdleBackends = 8
	// The budget for frames that carry no request: h2BudgetBurst at once,
	// h2BudgetRate a second after that.
	h2BudgetBurst = 400
	h2BudgetRate  = 40
	// h2MaxFields bounds the fields kept from one block before cookie
	// pairs are joined; the limit on fields is maxHeaders after that.
	h2MaxFields = 4 * maxHeaders
	// The streams of one source on all its connections are at most
	// h2SourceStreams times h2-streams, and the streams of all sources
	// h2TotalStreams times connections-total. A source on the
	// trusted network, and a trusted hop, are not counted, as for the
	// connection caps.
	h2SourceStreams = 4
	h2TotalStreams  = 2
	// h2MinBodyRate is the least average rate, in bytes a second, of a
	// request body after the grace of the header timeout from the opening
	// of its stream. A body that falls behind is answered 408.
	h2MinBodyRate = 1024
)

var errH2Stream = errors.New("frontdoor: HTTP/2 stream ended")

// h2Wakes counts the waits of stream goroutines that ended. Tests read it.
var h2Wakes atomic.Int64

// h2Sources counts the open HTTP/2 streams of each source and of all
// sources, for the caps on connections. The zero value is ready.
type h2Sources struct {
	mu     sync.Mutex
	counts map[netip.Addr]int
	total  int
}

// open counts a new stream of src. It returns the cap that refuses it, or
// "" when the stream is counted; counted is false for a source that is not
// capped.
func (c *h2Sources) open(cfg *Config, src netip.Addr) (refused string, counted bool) {
	if cfg.Trusted(src) || inPrefixes(cfg.TrustedHops, src) {
		return "", false
	}
	key := sourceKey(src)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts == nil {
		c.counts = map[netip.Addr]int{}
	}
	switch {
	case c.counts[key] >= h2SourceStreams*cfg.H2Streams:
		return "h2-streams-per-source", false
	case c.total >= h2TotalStreams*cfg.ConnsTotal:
		return "h2-streams-total", false
	}
	c.counts[key]++
	c.total++
	return "", true
}

// close gives back a stream open counted.
func (c *h2Sources) close(src netip.Addr) {
	key := sourceKey(src)
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.counts[key] > 0 {
		if c.counts[key]--; c.counts[key] == 0 {
			delete(c.counts, key)
		}
		c.total--
	}
}

type idleBackend struct {
	c  net.Conn
	br *bufio.Reader
}

type h2Conn struct {
	s    *Server
	c    net.Conn
	br   *bufio.Reader
	peer netip.AddrPort
	cap  *StreamCap

	wmu  sync.Mutex
	bw   *bufio.Writer
	werr error

	mu          sync.Mutex
	streams     map[uint32]*h2Stream
	sendWin     int64 // what the client lets the connection send
	sendPeak    int64 // the most the client has let it send at once
	peerInitial int64 // the client's initial stream window
	recvWin     int64 // what the client may still send
	unacked     int64 // bytes read and not yet given back to the client
	closed      bool
	idle        []idleBackend
	wg          sync.WaitGroup

	// Used by the reading goroutine only.
	dec         *hpackDecoder
	lastID      uint32
	inBlock     bool
	block       []byte
	blockStream uint32
	blockEnd    bool
	blockSince  time.Time
	tokens      float64
	tokensAt    time.Time
	goAway      bool
}

// h2Stream is one request. It is the client connection of that request for
// the code that serves it: Read returns the request body, Write sends
// response body bytes.
type h2Stream struct {
	h  *h2Conn
	id uint32
	// cond is signalled for a change on this stream; it uses h.mu. Each
	// stream has its own, so a frame for one stream wakes that stream
	// only.
	cond *sync.Cond
	// opened is when the stream opened; the minimum body rate counts
	// from it.
	opened time.Time
	// counted says the stream is counted in the server's per-source and
	// total stream caps.
	counted bool

	// Guarded by h.mu.
	buf      []byte
	recvEnd  bool  // the client ended its side
	recvErr  error // why the body cannot be read
	reset    bool  // the stream is over, by either side
	sendWin  int64
	sendPeak int64 // the most the client has let the stream send at once
	waitConn bool  // a write waits for the connection's window
	recvWin  int64
	unacked  int64
	declared int64 // content length, or -1
	received int64
	max      int64
	backend  net.Conn
	readBy   time.Time
	writeBy  time.Time
	// start begins the request's work; it is nil once begun. A request
	// whose body has not begun has no goroutine and no buffers yet:
	// it begins at its first DATA frame, at the end of its side, at a
	// refusal of its body, or at the header timeout, whichever is first.
	start func()
	timer *time.Timer

	// Used by the goroutine that serves the request only.
	headSent  bool
	responded bool
}

// serveH2 serves one HTTP/2 connection. r yields the client's bytes from
// the connection preface on.
func (s *Server) serveH2(c net.Conn, r io.Reader, peer netip.AddrPort) {
	cfg := s.rt.Load().cfg
	h := &h2Conn{
		s: s, c: c, peer: peer, cap: NewStreamCap(cfg.H2Streams),
		br: bufio.NewReaderSize(r, h2ReadBuffer), bw: bufio.NewWriterSize(c, h2ReadBuffer),
		streams: map[uint32]*h2Stream{}, sendWin: h2DefaultWin, sendPeak: h2DefaultWin, peerInitial: h2DefaultWin, recvWin: h2ConnWindow,
		dec: newHpackDecoder(hpackTableSize), tokens: h2BudgetBurst, tokensAt: time.Now(),
	}
	defer h.shutdown()

	c.SetReadDeadline(time.Now().Add(cfg.HeaderTimeout))
	var preface [len(h2Preface)]byte
	if _, err := io.ReadFull(h.br, preface[:]); err != nil || string(preface[:]) != h2Preface {
		return
	}
	var set []byte
	set = appendH2Setting(set, h2SetMaxStreams, uint32(cfg.H2Streams))
	set = appendH2Setting(set, h2SetInitialWindow, h2StreamWindow)
	set = appendH2Setting(set, h2SetMaxHeaderList, maxHeaderBytes)
	out := appendH2Frame(nil, h2Settings, 0, 0, set)
	out = appendH2Frame(out, h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, h2ConnWindow-h2DefaultWin))
	if h.writeRaw(out) != nil {
		return
	}

	first := true
	for {
		switch {
		case first:
		case h.inBlock:
			// A header block is a request head: it has the header
			// timeout, however many frames carry it (section 9).
			c.SetReadDeadline(h.blockSince.Add(s.rt.Load().cfg.HeaderTimeout))
		default:
			c.SetReadDeadline(time.Now().Add(s.idleFor(s.rt.Load().cfg, h.peer.Addr())))
		}
		f, payload, err := peekH2Frame(h.br)
		if err != nil {
			var he *h2Error
			if errors.As(err, &he) {
				h.fail(he)
			} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
				if !first && !h.inBlock && h.active() > 0 {
					continue // the requests in progress have their own clocks
				}
				h.sendGoAway(h2NoError)
			}
			return
		}
		if first && (f.Type != h2Settings || f.has(h2FlagAck)) {
			h.fail(h2ConnError(h2ProtocolError, "no SETTINGS after the preface"))
			return
		}
		first = false
		he := h.handle(&f, payload)
		if he != nil && he.Stream != 0 {
			h.resetStream(he.Stream, he.Code)
			he = h.spend()
		}
		if he != nil {
			h.fail(he)
			return
		}
		h.br.Discard(h2FrameHeader + int(f.Length))
		if h.goAway && !h.inBlock && h.active() == 0 {
			return
		}
	}
}

func (h *h2Conn) active() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.streams)
}

// spend takes one frame out of the budget for frames that carry no request.
func (h *h2Conn) spend() *h2Error {
	now := time.Now()
	h.tokens = min(h2BudgetBurst, h.tokens+now.Sub(h.tokensAt).Seconds()*h2BudgetRate)
	h.tokensAt = now
	if h.tokens < 1 {
		return h2ConnError(h2EnhanceYourCalm, "HTTP/2 flood of frames that carry no request")
	}
	h.tokens--
	return nil
}

// fail ends the connection for a protocol error and reports it like any
// other framing reject.
func (h *h2Conn) fail(e *h2Error) {
	s := h.s
	now := s.opt.Now()
	s.Stats.Rejected.Add(1)
	s.ring.Put(&Record{Time: now, Source: h.peer.Addr(), Flags: FlagHit | FlagRejected, Rule: RuleFraming, Detail: e.Reason})
	s.emit(Event{Time: now, Rule: RuleFraming, Action: cases.Reject, Source: h.peer.Addr(), Detail: e.Reason})
	h.sendGoAway(e.Code)
}

func (h *h2Conn) sendGoAway(code uint32) {
	p := binary.BigEndian.AppendUint32(nil, h.lastID)
	h.writeFrame(h2GoAway, 0, 0, binary.BigEndian.AppendUint32(p, code))
}

// shutdown ends every stream, closes the connection, and waits for the
// requests in progress to notice.
func (h *h2Conn) shutdown() {
	h.mu.Lock()
	h.closed = true
	for _, st := range h.streams {
		h.killLocked(st)
	}
	for _, b := range h.idle {
		b.c.Close()
		putBufioReader(b.br)
	}
	h.idle = nil
	h.mu.Unlock()
	h.c.Close()
	h.wg.Wait()
}

// killLocked ends a stream: its body reads and response writes fail, and
// the web server connection working for it is closed so that work stops.
// A stream whose work has not begun is given back at once.
func (h *h2Conn) killLocked(st *h2Stream) {
	st.reset = true
	if st.recvErr == nil {
		st.recvErr = errH2Stream
	}
	st.buf = nil
	if st.backend != nil {
		st.backend.Close()
	}
	if st.start != nil {
		st.start = nil
		st.timer.Stop()
		delete(h.streams, st.id)
		h.release(st)
		h.wg.Done()
	}
	st.cond.Broadcast()
}

// beginLocked begins the work of a stream that waits for its body.
func (h *h2Conn) beginLocked(st *h2Stream) {
	if st.start == nil {
		return
	}
	start := st.start
	st.start = nil
	if st.timer != nil {
		st.timer.Stop()
	}
	go start()
}

// release gives back the stream's slots in the connection's cap and the
// server's caps.
func (h *h2Conn) release(st *h2Stream) {
	h.cap.Close()
	if st.counted {
		h.s.h2s.close(h.peer.Addr())
	}
}

// resetStream ends a stream for an error the front door found.
func (h *h2Conn) resetStream(id, code uint32) {
	h.mu.Lock()
	if st := h.streams[id]; st != nil {
		h.killLocked(st)
	}
	h.mu.Unlock()
	h.writeFrame(h2RSTStream, 0, id, binary.BigEndian.AppendUint32(nil, code))
}

func (h *h2Conn) writeRaw(b []byte) error {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.werr != nil {
		return h.werr
	}
	h.c.SetWriteDeadline(time.Now().Add(h.s.opt.WriteTimeout))
	h.bw.Write(b)
	return h.flushLocked()
}

func (h *h2Conn) writeFrame(typ, flags uint8, stream uint32, payload []byte) error {
	h.wmu.Lock()
	defer h.wmu.Unlock()
	if h.werr != nil {
		return h.werr
	}
	var head [h2FrameHeader]byte
	h.c.SetWriteDeadline(time.Now().Add(h.s.opt.WriteTimeout))
	h.bw.Write(appendH2Header(head[:0], len(payload), typ, flags, stream))
	h.bw.Write(payload)
	return h.flushLocked()
}

func (h *h2Conn) flushLocked() error {
	if err := h.bw.Flush(); err != nil {
		// A client that does not read ends the connection for every
		// stream on it.
		h.werr = err
		h.c.Close()
	}
	return h.werr
}

// creditLocked gives n read or dropped bytes back to the client's windows
// and returns the updates that are now worth a frame.
func (h *h2Conn) creditLocked(st *h2Stream, n int64) (conn, stream uint32) {
	h.unacked += n
	if h.unacked >= h2ConnWindow/4 {
		conn = uint32(h.unacked)
		h.recvWin += h.unacked
		h.unacked = 0
	}
	if st != nil {
		st.unacked += n
		if !st.recvEnd && !st.reset && st.unacked >= h2StreamWindow/4 {
			stream = uint32(st.unacked)
			st.recvWin += st.unacked
			st.unacked = 0
		}
	}
	return conn, stream
}

func (h *h2Conn) sendUpdates(id, conn, stream uint32) {
	if conn > 0 {
		h.writeFrame(h2WindowUpdate, 0, 0, binary.BigEndian.AppendUint32(nil, conn))
	}
	if stream > 0 {
		h.writeFrame(h2WindowUpdate, 0, id, binary.BigEndian.AppendUint32(nil, stream))
	}
}

// idleStream reports whether a stream number was never opened by the client.
func (h *h2Conn) idleStream(id uint32) bool { return id%2 == 0 || id > h.lastID }

func (h *h2Conn) handle(f *h2Frame, payload []byte) *h2Error {
	if h.inBlock && (f.Type != h2Continuation || f.Stream != h.blockStream) {
		return h2ConnError(h2ProtocolError, "header block interrupted by another frame")
	}
	if he := f.parse(payload); he != nil {
		return he
	}
	switch f.Type {
	case h2Data:
		return h.onData(f)
	case h2Headers:
		return h.onHeaders(f)
	case h2Continuation:
		if !h.inBlock {
			return h2ConnError(h2ProtocolError, "CONTINUATION with no header block")
		}
		return h.onFragment(f)
	case h2RSTStream:
		h.mu.Lock()
		st := h.streams[f.Stream]
		if st != nil {
			h.killLocked(st)
		}
		h.mu.Unlock()
		if st == nil && h.idleStream(f.Stream) {
			return h2ConnError(h2ProtocolError, "RST_STREAM on an idle stream")
		}
		return h.spend()
	case h2Settings:
		if f.has(h2FlagAck) {
			return nil
		}
		if he := h.onSettings(f.Settings); he != nil {
			return he
		}
		h.writeFrame(h2Settings, h2FlagAck, 0, nil)
		return h.spend()
	case h2Ping:
		if f.has(h2FlagAck) {
			return nil
		}
		h.writeFrame(h2Ping, h2FlagAck, 0, f.Data)
		return h.spend()
	case h2GoAway:
		h.goAway = true
		return nil
	case h2WindowUpdate:
		return h.onWindowUpdate(f)
	}
	return h.spend() // PRIORITY and frame types this build does not know
}

func (h *h2Conn) onSettings(list []h2Setting) *h2Error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, set := range list {
		switch set.ID {
		case h2SetEnablePush:
			if set.Value > 1 {
				return h2ConnError(h2ProtocolError, "malformed SETTINGS value")
			}
		case h2SetMaxFrame:
			if set.Value < h2MaxFrame || set.Value > 1<<24-1 {
				return h2ConnError(h2ProtocolError, "malformed SETTINGS value")
			}
		case h2SetInitialWindow:
			if set.Value > h2MaxWindow {
				return h2ConnError(h2FlowControlError, "initial window over the maximum")
			}
			delta := int64(set.Value) - h.peerInitial
			h.peerInitial = int64(set.Value)
			for _, st := range h.streams {
				if st.sendWin += delta; st.sendWin > h2MaxWindow {
					return h2ConnError(h2FlowControlError, "stream window over the maximum")
				}
				st.sendPeak = max(st.sendPeak+delta, st.sendWin)
				st.cond.Broadcast()
			}
		}
		// The table size and the header list size are the client's
		// limits on what the front door sends: it never indexes a
		// field, and the web server's header is already capped.
	}
	return nil
}

// onWindowUpdate takes the client's credit. Credit for what the front
// door sent is free; credit given while the window was already at the most
// the client had ever given, which no send needed, and credit for a stream
// that is over, count against the frame budget. Only the streams waiting
// for that window are woken.
func (h *h2Conn) onWindowUpdate(f *h2Frame) *h2Error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if f.Stream == 0 {
		before, peak := h.sendWin, h.sendPeak
		if h.sendWin += int64(f.Value); h.sendWin > h2MaxWindow {
			return h2ConnError(h2FlowControlError, "connection window over the maximum")
		}
		h.sendPeak = max(peak, h.sendWin)
		for _, st := range h.streams {
			if st.waitConn {
				st.cond.Broadcast()
			}
		}
		if before >= peak {
			return h.spend()
		}
		return nil
	}
	st := h.streams[f.Stream]
	if st == nil {
		if h.idleStream(f.Stream) {
			return h2ConnError(h2ProtocolError, "WINDOW_UPDATE on an idle stream")
		}
		return h.spend()
	}
	before, peak := st.sendWin, st.sendPeak
	if st.sendWin += int64(f.Value); st.sendWin > h2MaxWindow {
		return &h2Error{Code: h2FlowControlError, Stream: f.Stream}
	}
	st.sendPeak = max(peak, st.sendWin)
	st.cond.Broadcast()
	if before >= peak {
		return h.spend()
	}
	return nil
}

func (h *h2Conn) onData(f *h2Frame) *h2Error {
	total := int64(f.Length) // padding is flow controlled too
	h.mu.Lock()
	if h.recvWin -= total; h.recvWin < 0 {
		h.mu.Unlock()
		return h2ConnError(h2FlowControlError, "DATA over the connection window")
	}
	st := h.streams[f.Stream]
	if st == nil {
		// The request was already answered or reset; DATA that was on
		// its way is dropped.
		conn, _ := h.creditLocked(nil, total)
		h.mu.Unlock()
		h.sendUpdates(0, conn, 0)
		if h.idleStream(f.Stream) {
			return h2ConnError(h2ProtocolError, "DATA on an idle stream")
		}
		return nil
	}
	var he *h2Error
	kept := int64(0)
	switch {
	case st.recvEnd:
		he = &h2Error{Code: h2StreamClosed, Stream: f.Stream}
	case st.recvWin-total < 0:
		he = &h2Error{Code: h2FlowControlError, Stream: f.Stream}
	case st.recvErr != nil:
	default:
		st.received += int64(len(f.Data))
		switch {
		case st.declared >= 0 && st.received > st.declared:
			st.recvErr = refuse(400, "body longer than its content length")
		case st.declared < 0 && st.received > st.max:
			st.recvErr = refuse(413, "body over the site maximum")
		default:
			st.buf = append(st.buf, f.Data...)
			kept = int64(len(f.Data))
		}
	}
	st.recvWin -= total
	if he == nil && f.has(h2FlagEndStream) {
		h.endLocked(st)
	}
	conn, stream := h.creditLocked(st, total-kept)
	if he == nil {
		h.beginLocked(st)
	}
	st.cond.Broadcast()
	h.mu.Unlock()
	h.sendUpdates(f.Stream, conn, stream)
	if he == nil && len(f.Data) == 0 && !f.has(h2FlagEndStream) {
		return h.spend()
	}
	return he
}

// endLocked records that the client ended its side of a stream.
func (h *h2Conn) endLocked(st *h2Stream) {
	st.recvEnd = true
	if st.recvErr == nil && st.declared >= 0 && st.received != st.declared {
		st.recvErr = refuse(400, "body shorter than its content length")
	}
}

func (h *h2Conn) onHeaders(f *h2Frame) *h2Error {
	if f.Stream%2 == 0 {
		return h2ConnError(h2ProtocolError, "request on a stream number a client cannot open")
	}
	h.block = append(h.block[:0], f.Data...)
	h.blockStream, h.blockEnd = f.Stream, f.has(h2FlagEndStream)
	h.inBlock, h.blockSince = true, time.Now()
	return h.fragmentDone(f)
}

func (h *h2Conn) onFragment(f *h2Frame) *h2Error {
	if len(h.block)+len(f.Data) > maxHeaderBytes {
		return h2ConnError(h2EnhanceYourCalm, "HTTP/2 header block too large")
	}
	h.block = append(h.block, f.Data...)
	return h.fragmentDone(f)
}

func (h *h2Conn) fragmentDone(f *h2Frame) *h2Error {
	if !f.has(h2FlagEndHeaders) {
		if len(f.Data) == 0 {
			return h.spend()
		}
		return nil
	}
	h.inBlock = false
	// The block is decoded whatever becomes of the stream: the
	// compression table is the connection's.
	var fields []Header
	size, over := 0, false
	err := h.dec.decode(h.block, func(name, value string) {
		size += len(name) + len(value) + 32
		if over || size > maxHeaderBytes || len(fields) >= h2MaxFields {
			over = true
			return
		}
		fields = append(fields, Header{name, value})
	})
	if err != nil {
		return h2ConnError(h2CompressionError, "malformed HTTP/2 header block")
	}
	id := h.blockStream
	h.mu.Lock()
	st := h.streams[id]
	if st != nil {
		// Trailers. They are not forwarded; they end the body.
		var he *h2Error
		if !h.blockEnd || st.recvEnd {
			he = &h2Error{Code: h2ProtocolError, Stream: id}
		} else {
			h.endLocked(st)
			h.beginLocked(st)
			st.cond.Broadcast()
		}
		h.mu.Unlock()
		return he
	}
	h.mu.Unlock()
	if id <= h.lastID {
		// Trailers of a request that was already answered or reset.
		return h.spend()
	}
	h.lastID = id
	return h.open(id, fields, over, h.blockEnd)
}

// open starts the request of a new stream.
func (h *h2Conn) open(id uint32, fields []Header, over, endStream bool) *h2Error {
	s := h.s
	if !h.cap.Open() {
		now := s.opt.Now()
		s.Stats.Refused.Add(1)
		s.emit(Event{Time: now, Rule: RuleCapConnections, Action: cases.Reject, Source: h.peer.Addr(), Detail: "h2-streams"})
		h.writeFrame(h2RSTStream, 0, id, binary.BigEndian.AppendUint32(nil, h2RefusedStream))
		return h.spend()
	}
	rt := s.rt.Load()
	// The streams of the source on all its connections, and of all
	// sources.
	capped, counted := s.h2s.open(rt.cfg, h.peer.Addr())
	if capped != "" {
		h.cap.Close()
		now := s.opt.Now()
		s.Stats.Refused.Add(1)
		s.emit(Event{Time: now, Rule: RuleCapConnections, Action: cases.Reject, Source: h.peer.Addr(), Detail: capped})
		h.writeFrame(h2RSTStream, 0, id, binary.BigEndian.AppendUint32(nil, h2RefusedStream))
		return h.spend()
	}
	var req *Request
	var rej error
	if over {
		rej = refuse(431, "header too large")
	} else {
		req, rej = h2Request(fields, endStream, rt.limits)
	}
	st := &h2Stream{h: h, id: id, opened: time.Now(), counted: counted, recvWin: h2StreamWindow, recvEnd: endStream, declared: -1, max: rt.cfg.MaxBody}
	st.cond = sync.NewCond(&h.mu)
	if req != nil && !req.Chunked {
		st.declared = req.ContentLength
	}
	h.wg.Add(1)
	st.start = func() { h.run(st, rt, req, rej) }
	h.mu.Lock()
	st.sendWin, st.sendPeak = h.peerInitial, h.peerInitial
	h.streams[id] = st
	if rej != nil || req == nil || !req.HasBody || endStream || req.Get("Expect") != "" {
		h.beginLocked(st)
	} else {
		// The work begins with the body; a body that does not begin
		// within the header timeout is answered by the minimum rate.
		st.timer = time.AfterFunc(rt.cfg.HeaderTimeout, func() {
			h.mu.Lock()
			h.beginLocked(st)
			h.mu.Unlock()
		})
	}
	h.mu.Unlock()
	return nil
}

// run serves one stream's request and ends the stream.
func (h *h2Conn) run(st *h2Stream, rt *inForce, req *Request, rej error) {
	defer h.wg.Done()
	s := h.s
	bw := getH2Writer(st)
	defer putH2Writer(bw)
	cs := &connState{c: st, peer: h.peer, h2: st, bw: bw}
	var winBuf *[]byte
	defer func() { putWindowBuf(winBuf) }()
	keep, faulted := false, false
	func() {
		// A fault while serving this stream ends the client connection it
		// is on, and no other. What follows still gives back the stream's
		// slot and its web server connection.
		defer func() {
			if v := recover(); v != nil {
				keep, faulted = false, true
				h.c.Close()
				s.fault(h.peer.Addr(), v)
			}
		}()
		var refused *RejectError
		if errors.As(rej, &refused) {
			now := s.opt.Now()
			s.Stats.Rejected.Add(1)
			s.ring.Put(&Record{Time: now, Source: h.peer.Addr(), Status: uint16(refused.Status), Flags: FlagHit | FlagRejected, Rule: RuleFraming, Detail: refused.Reason})
			s.emit(Event{Time: now, Rule: RuleFraming, Action: cases.Reject, Source: h.peer.Addr(), Detail: refused.Reason, Status: uint16(refused.Status)})
			s.respond(cs, refused.Status, refused.Reason)
		} else {
			winBuf = getWindowBuf(rt.cfg.Window)
			cs.buf = *winBuf
			keep = s.serveRequest(cs, rt, req)
		}
	}()

	h.mu.Lock()
	delete(h.streams, st.id)
	dead := st.reset || h.closed || faulted
	half := !st.recvEnd
	st.reset, st.backend, st.buf = true, nil, nil
	if keep && !dead && cs.backend != nil && len(h.idle) < h2IdleBackends {
		h.idle = append(h.idle, idleBackend{cs.backend, cs.bbr})
		cs.backend, cs.bbr = nil, nil
	}
	h.mu.Unlock()
	cs.dropBackend()
	// The slots are given back before the client can learn the stream has
	// ended, so its next stream is never counted against this one.
	h.release(st)
	switch {
	case dead:
	case st.headSent && (keep || st.responded):
		h.writeFrame(h2Data, h2FlagEndStream, st.id, nil)
		if half {
			// The answer did not need the rest of the body.
			h.writeFrame(h2RSTStream, 0, st.id, binary.BigEndian.AppendUint32(nil, h2NoError))
		}
	default:
		h.writeFrame(h2RSTStream, 0, st.id, binary.BigEndian.AppendUint32(nil, h2InternalError))
	}
}

func (h *h2Conn) takeIdle() (idleBackend, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if n := len(h.idle); n > 0 {
		b := h.idle[n-1]
		h.idle = h.idle[:n-1]
		return b, true
	}
	return idleBackend{}, false
}

// waitLocked waits for a change on the stream, or for the deadline.
func (st *h2Stream) waitLocked(by time.Time) {
	defer h2Wakes.Add(1)
	if by.IsZero() {
		st.cond.Wait()
		return
	}
	t := time.AfterFunc(time.Until(by), func() {
		st.h.mu.Lock()
		st.cond.Broadcast()
		st.h.mu.Unlock()
	})
	st.cond.Wait()
	t.Stop()
}

// paceBy is when the next body byte is due at the minimum rate: the grace
// of the header timeout from the opening of the stream, and then one
// second for each h2MinBodyRate bytes received.
func (st *h2Stream) paceBy() time.Time {
	grace := st.h.s.rt.Load().cfg.HeaderTimeout
	return st.opened.Add(grace + time.Duration(min(st.received+1, 1<<40))*(time.Second/h2MinBodyRate))
}

// track records the web server connection working for the stream, so that
// a reset closes it. It returns false when the stream is already over.
func (st *h2Stream) track(c net.Conn) bool {
	st.h.mu.Lock()
	defer st.h.mu.Unlock()
	if st.reset || st.h.closed {
		return false
	}
	st.backend = c
	return true
}

// Read returns request body bytes, io.EOF at the end of the body, and a
// *RejectError for a body the front door refuses.
func (st *h2Stream) Read(p []byte) (int, error) {
	h := st.h
	h.mu.Lock()
	for len(st.buf) == 0 && !st.recvEnd && st.recvErr == nil {
		now := time.Now()
		if !st.readBy.IsZero() && !now.Before(st.readBy) {
			h.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		pace := st.paceBy()
		if !now.Before(pace) {
			h.mu.Unlock()
			return 0, refuse(408, "request body slower than the minimum rate")
		}
		by := st.readBy
		if by.IsZero() || pace.Before(by) {
			by = pace
		}
		st.waitLocked(by)
	}
	if len(st.buf) > 0 {
		n := copy(p, st.buf)
		st.buf = st.buf[:copy(st.buf, st.buf[n:])]
		conn, stream := h.creditLocked(st, int64(n))
		h.mu.Unlock()
		h.sendUpdates(st.id, conn, stream)
		return n, nil
	}
	err := st.recvErr
	h.mu.Unlock()
	if err == nil {
		err = io.EOF
	}
	return 0, err
}

// bodyEnded reports whether the end of the request body has arrived and
// all of it was read.
func (st *h2Stream) bodyEnded() bool {
	st.h.mu.Lock()
	defer st.h.mu.Unlock()
	return len(st.buf) == 0 && st.recvEnd && st.recvErr == nil
}

// Write sends response body bytes as DATA, as fast as the client's windows
// allow.
func (st *h2Stream) Write(p []byte) (int, error) {
	h := st.h
	n := 0
	for len(p) > 0 {
		h.mu.Lock()
		var q int64
		for {
			if st.reset || h.closed {
				h.mu.Unlock()
				return n, errH2Stream
			}
			if q = min(int64(len(p)), h2MaxFrame, st.sendWin, h.sendWin); q > 0 {
				break
			}
			if !st.writeBy.IsZero() && !time.Now().Before(st.writeBy) {
				h.mu.Unlock()
				return n, os.ErrDeadlineExceeded
			}
			// A connection WINDOW_UPDATE wakes only the writes that wait
			// for the connection's window.
			st.waitConn = st.sendWin > 0
			st.waitLocked(st.writeBy)
			st.waitConn = false
		}
		st.sendWin -= q
		h.sendWin -= q
		h.mu.Unlock()
		if err := h.writeFrame(h2Data, 0, st.id, p[:q]); err != nil {
			return n, err
		}
		n += int(q)
		p = p[q:]
	}
	return n, nil
}

func (st *h2Stream) Close() error         { return nil }
func (st *h2Stream) LocalAddr() net.Addr  { return st.h.c.LocalAddr() }
func (st *h2Stream) RemoteAddr() net.Addr { return st.h.c.RemoteAddr() }

func (st *h2Stream) SetDeadline(t time.Time) error {
	st.SetReadDeadline(t)
	return st.SetWriteDeadline(t)
}

func (st *h2Stream) SetReadDeadline(t time.Time) error {
	st.h.mu.Lock()
	st.readBy = t
	st.cond.Broadcast()
	st.h.mu.Unlock()
	return nil
}

func (st *h2Stream) SetWriteDeadline(t time.Time) error {
	st.h.mu.Lock()
	st.writeBy = t
	st.cond.Broadcast()
	st.h.mu.Unlock()
	return nil
}

// h2Busy answers 503 to the first request of a connection that is over the
// site's total limit, and tells the client to open no more streams on it.
// Only frame headers are read; no header block is decoded.
func h2Busy(c net.Conn) error {
	if _, err := c.Write(appendH2Frame(nil, h2Settings, 0, 0, nil)); err != nil {
		return err
	}
	var preface [len(h2Preface)]byte
	if _, err := io.ReadFull(c, preface[:]); err != nil {
		return err
	}
	if string(preface[:]) != h2Preface {
		return errH2Stream
	}
	var id uint32
	for budget := 64 << 10; id == 0; {
		var head [h2FrameHeader]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return err
		}
		f := parseH2Header(head[:])
		if f.Type == h2Headers && f.Stream%2 == 1 {
			id = f.Stream
			break
		}
		if budget -= h2FrameHeader + int(f.Length); budget < 0 {
			return errH2Stream
		}
		if _, err := io.CopyN(io.Discard, c, int64(f.Length)); err != nil {
			return err
		}
	}
	block := appendHpackField(nil, ":status", "503")
	block = appendHpackField(block, "retry-after", "5")
	out := appendH2Block(nil, id, block, true)
	goAway := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, id), h2NoError)
	_, err := c.Write(appendH2Frame(out, h2GoAway, 0, 0, goAway))
	return err
}

// writeHead sends a response head. The fields are written as literals.
func (st *h2Stream) writeHead(status int, fields []Header) error {
	st.h.mu.Lock()
	dead := st.reset || st.h.closed
	st.h.mu.Unlock()
	if dead {
		return errH2Stream
	}
	block := appendHpackField(make([]byte, 0, 256), ":status", strconv.Itoa(status))
	for _, f := range fields {
		block = appendHpackField(block, f.Name, f.Value)
	}
	if status >= 200 {
		st.headSent = true
	}
	return st.h.writeRaw(appendH2Block(nil, st.id, block, false))
}

// writeResponse sends the head of the web server's response in the front
// door's own framing: the stream frames the body, so no header does.
func (st *h2Stream) writeResponse(resp *Response, length int64, extra []Header, strip map[string]bool) error {
	fields := make([]Header, 0, len(resp.Headers)+len(extra)+1)
	for i, list := range [][]Header{resp.Headers, extra} {
		for _, h := range list {
			lower := strings.ToLower(h.Name)
			if responseHop[lower] || (i == 0 && strip[lower]) {
				continue
			}
			fields = append(fields, Header{lower, h.Value})
		}
	}
	if resp.Status >= 200 && length >= 0 {
		fields = append(fields, Header{"content-length", strconv.FormatInt(length, 10)})
	}
	return st.writeHead(resp.Status, fields)
}

// respond writes a response of the front door's own on the stream. The
// stream ends when the request's work does.
func (st *h2Stream) respond(status int, text string) {
	if st.headSent {
		return
	}
	body := text + "\n"
	st.SetWriteDeadline(time.Now().Add(10 * time.Second))
	err := st.writeHead(status, []Header{
		{"content-type", "text/plain; charset=utf-8"}, {"content-length", strconv.Itoa(len(body))},
	})
	if err == nil {
		_, err = st.Write([]byte(body))
	}
	st.responded = err == nil
}

func hasUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			return true
		}
	}
	return false
}

// h2Request builds the request of one stream from its decoded fields. It
// is the HTTP/2 counterpart of ReadRequest and ends in the same checks; the
// result is what the re-writer forwards as HTTP/1.1.
func h2Request(fields []Header, endStream bool, lim Limits) (*Request, error) {
	req := &Request{Minor: 1}
	var pseudo [4]string
	var seen [4]bool
	regular := false
	headers := make([]Header, 1, len(fields)+2) // the first is Host
	var cookie, hosts []string
	for _, f := range fields {
		if strings.HasPrefix(f.Name, ":") {
			i := -1
			switch f.Name {
			case ":method":
				i = 0
			case ":scheme":
				i = 1
			case ":authority":
				i = 2
			case ":path":
				i = 3
			}
			if i < 0 || seen[i] || regular {
				return nil, refuse(400, "malformed pseudo-header fields")
			}
			seen[i], pseudo[i] = true, f.Value
			continue
		}
		regular = true
		if !isToken(f.Name) || hasUpper(f.Name) {
			return nil, refuse(400, "malformed header field")
		}
		value := strings.Trim(f.Value, " \t")
		if !validValue(value) {
			return nil, refuse(400, "control byte in a header value")
		}
		switch f.Name {
		case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
			return nil, refuse(400, "connection header field in HTTP/2")
		case "te":
			if !strings.EqualFold(value, "trailers") {
				return nil, refuse(400, "connection header field in HTTP/2")
			}
		case "host":
			hosts = append(hosts, value)
			continue
		case "cookie":
			// Cookie pairs may arrive as separate fields; the web
			// server is sent one.
			cookie = append(cookie, value)
			continue
		}
		headers = append(headers, Header{f.Name, value})
	}
	method, scheme, authority, path := pseudo[0], strings.ToLower(pseudo[1]), pseudo[2], pseudo[3]
	if !seen[0] || !seen[1] || !seen[3] {
		return nil, refuse(400, "malformed pseudo-header fields")
	}
	if !isToken(method) || len(method) > maxMethod {
		return nil, refuse(400, "malformed method")
	}
	if method == "CONNECT" {
		return nil, refuse(405, "CONNECT is not served")
	}
	if scheme != "http" && scheme != "https" {
		return nil, refuse(400, "unsupported scheme")
	}
	req.Method = method
	if !strings.HasPrefix(path, "/") && !(path == "*" && method == "OPTIONS") {
		return nil, refuse(400, "malformed request target")
	}
	if _, err := req.setTarget(path); err != nil {
		return nil, err
	}
	switch {
	case len(hosts) > 1 || (authority == "" && len(hosts) == 0):
		return nil, refuse(400, "request must carry exactly one Host")
	case authority == "":
		authority = hosts[0]
	case len(hosts) == 1 && !strings.EqualFold(hosts[0], authority):
		return nil, refuse(400, "authority and Host disagree")
	}
	if !validValue(authority) {
		return nil, refuse(400, "malformed Host")
	}
	headers[0] = Header{"Host", authority}
	if len(cookie) > 0 {
		headers = append(headers, Header{"cookie", strings.Join(cookie, "; ")})
	}
	if len(headers) > maxHeaders {
		return nil, refuse(431, "too many header fields")
	}
	req.Headers = headers
	if err := req.finish(lim, ""); err != nil {
		return nil, err
	}
	switch {
	case req.HasBody && endStream && req.ContentLength > 0:
		return nil, refuse(400, "body shorter than its content length")
	case !req.HasBody && !endStream:
		// A body with no declared length is forwarded chunked.
		req.Chunked, req.HasBody, req.ContentLength = true, true, -1
	}
	return req, nil
}

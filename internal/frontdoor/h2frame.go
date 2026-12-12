package frontdoor

import (
	"bufio"
	"encoding/binary"
)

// The HTTP/2 framer (RFC 9113 sections 4 and 6). It reads one frame at a
// time out of a fixed buffer and checks the sizes and stream numbers each
// frame type fixes; what a frame means for the connection is in h2.go.

const (
	h2Preface     = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	h2FrameHeader = 9
	// h2MaxFrame is the largest payload read or written: the protocol
	// default, which the front door never raises.
	h2MaxFrame   = 16384
	h2ReadBuffer = 32 << 10
	h2MaxWindow  = 1<<31 - 1
	// Receive windows: what one stream and one connection may have in the
	// front door's memory before the request body is read.
	h2StreamWindow = 256 << 10
	h2ConnWindow   = 1 << 20
	h2DefaultWin   = 65535
)

const (
	h2Data = iota
	h2Headers
	h2Priority
	h2RSTStream
	h2Settings
	h2PushPromise
	h2Ping
	h2GoAway
	h2WindowUpdate
	h2Continuation
)

const (
	h2FlagEndStream  = 0x1
	h2FlagAck        = 0x1
	h2FlagEndHeaders = 0x4
	h2FlagPadded     = 0x8
	h2FlagPriority   = 0x20
)

const (
	h2NoError = iota
	h2ProtocolError
	h2InternalError
	h2FlowControlError
	h2SettingsTimeout
	h2StreamClosed
	h2FrameSizeError
	h2RefusedStream
	h2Cancel
	h2CompressionError
	h2ConnectError
	h2EnhanceYourCalm
	h2InadequateSecurity
)

const (
	h2SetHeaderTable   = 1
	h2SetEnablePush    = 2
	h2SetMaxStreams    = 3
	h2SetInitialWindow = 4
	h2SetMaxFrame      = 5
	h2SetMaxHeaderList = 6
)

// h2Error is a protocol error. Stream 0 ends the connection; any other
// number resets that stream.
type h2Error struct {
	Code   uint32
	Stream uint32
	Reason string
}

func (e *h2Error) Error() string { return "frontdoor: HTTP/2: " + e.Reason }

func h2ConnError(code uint32, reason string) *h2Error { return &h2Error{Code: code, Reason: reason} }

type h2Setting struct {
	ID    uint16
	Value uint32
}

// h2Frame is one parsed frame. Data aliases the read buffer and is valid
// until the next read.
type h2Frame struct {
	Length uint32
	Type   uint8
	Flags  uint8
	Stream uint32
	// Data is the DATA payload without padding, the header block fragment
	// of HEADERS and CONTINUATION, or the eight bytes of a PING.
	Data     []byte
	Settings []h2Setting
	// Value is the window increment, or the error code of RST_STREAM and
	// GOAWAY.
	Value uint32
}

func (f *h2Frame) has(flag uint8) bool { return f.Flags&flag != 0 }

func parseH2Header(b []byte) h2Frame {
	return h2Frame{
		Length: uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2]),
		Type:   b[3], Flags: b[4],
		Stream: binary.BigEndian.Uint32(b[5:9]) & h2MaxWindow,
	}
}

// parse checks the payload against the frame type and fills the frame.
func (f *h2Frame) parse(p []byte) *h2Error {
	size := func(reason string) *h2Error { return h2ConnError(h2FrameSizeError, reason) }
	onStream := func() *h2Error {
		if f.Stream == 0 {
			return h2ConnError(h2ProtocolError, "frame on stream 0 that belongs to a stream")
		}
		return nil
	}
	onConn := func() *h2Error {
		if f.Stream != 0 {
			return h2ConnError(h2ProtocolError, "connection frame on a stream")
		}
		return nil
	}
	switch f.Type {
	case h2Data, h2Headers:
		if err := onStream(); err != nil {
			return err
		}
		if f.has(h2FlagPadded) {
			if len(p) == 0 {
				return size("padded frame with no pad length")
			}
			pad := int(p[0])
			p = p[1:]
			if pad > len(p) {
				return h2ConnError(h2ProtocolError, "padding longer than the frame")
			}
			p = p[:len(p)-pad]
		}
		if f.Type == h2Headers && f.has(h2FlagPriority) {
			if len(p) < 5 {
				return size("HEADERS shorter than its priority")
			}
			p = p[5:]
		}
		f.Data = p
	case h2Continuation:
		if err := onStream(); err != nil {
			return err
		}
		f.Data = p
	case h2Priority:
		if err := onStream(); err != nil {
			return err
		}
		if len(p) != 5 {
			return &h2Error{Code: h2FrameSizeError, Stream: f.Stream, Reason: "PRIORITY of the wrong size"}
		}
	case h2RSTStream:
		if err := onStream(); err != nil {
			return err
		}
		if len(p) != 4 {
			return size("RST_STREAM of the wrong size")
		}
		f.Value = binary.BigEndian.Uint32(p)
	case h2Settings:
		if err := onConn(); err != nil {
			return err
		}
		if len(p)%6 != 0 || (f.has(h2FlagAck) && len(p) != 0) {
			return size("SETTINGS of the wrong size")
		}
		for ; len(p) > 0; p = p[6:] {
			f.Settings = append(f.Settings, h2Setting{binary.BigEndian.Uint16(p), binary.BigEndian.Uint32(p[2:])})
		}
	case h2PushPromise:
		return h2ConnError(h2ProtocolError, "PUSH_PROMISE from a client")
	case h2Ping:
		if err := onConn(); err != nil {
			return err
		}
		if len(p) != 8 {
			return size("PING of the wrong size")
		}
		f.Data = p
	case h2GoAway:
		if err := onConn(); err != nil {
			return err
		}
		if len(p) < 8 {
			return size("GOAWAY of the wrong size")
		}
		f.Value = binary.BigEndian.Uint32(p[4:])
	case h2WindowUpdate:
		if len(p) != 4 {
			return size("WINDOW_UPDATE of the wrong size")
		}
		f.Value = binary.BigEndian.Uint32(p) & h2MaxWindow
		if f.Value == 0 {
			return &h2Error{Code: h2ProtocolError, Stream: f.Stream, Reason: "WINDOW_UPDATE of zero"}
		}
	}
	return nil // a frame type this build does not know is ignored
}

// peekH2Frame returns the next frame header and its payload without taking
// them from br; the caller discards them when it is done. Nothing is lost
// when the read times out part of the way through a frame.
func peekH2Frame(br *bufio.Reader) (h2Frame, []byte, error) {
	b, err := br.Peek(h2FrameHeader)
	if err != nil {
		return h2Frame{}, nil, err
	}
	f := parseH2Header(b)
	if f.Length > h2MaxFrame {
		return f, nil, h2ConnError(h2FrameSizeError, "frame over the maximum size")
	}
	if b, err = br.Peek(h2FrameHeader + int(f.Length)); err != nil {
		return f, nil, err
	}
	return f, b[h2FrameHeader:], nil
}

func appendH2Header(dst []byte, length int, typ, flags uint8, stream uint32) []byte {
	return append(dst, byte(length>>16), byte(length>>8), byte(length), typ, flags,
		byte(stream>>24)&0x7f, byte(stream>>16), byte(stream>>8), byte(stream))
}

func appendH2Frame(dst []byte, typ, flags uint8, stream uint32, payload []byte) []byte {
	return append(appendH2Header(dst, len(payload), typ, flags, stream), payload...)
}

func appendH2Setting(dst []byte, id uint16, value uint32) []byte {
	dst = binary.BigEndian.AppendUint16(dst, id)
	return binary.BigEndian.AppendUint32(dst, value)
}

// appendH2Block frames one header block as HEADERS and, when it is longer
// than a frame, CONTINUATION.
func appendH2Block(dst []byte, stream uint32, block []byte, endStream bool) []byte {
	typ, flags := uint8(h2Headers), uint8(0)
	if endStream {
		flags = h2FlagEndStream
	}
	for {
		part := block[:min(len(block), h2MaxFrame)]
		block = block[len(part):]
		if len(block) == 0 {
			flags |= h2FlagEndHeaders
		}
		dst = appendH2Frame(dst, typ, flags, stream, part)
		if len(block) == 0 {
			return dst
		}
		typ, flags = h2Continuation, 0
	}
}

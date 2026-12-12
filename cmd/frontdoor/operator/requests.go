package operator

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
)

// Verb is one request of the entry. The list is closed.
//
//	unblock <source address>\n   remove a reject_auth for that source
//	refuse <source address>\n    refuse new connections from that source for one hour
//	admit <source address>\n     end that refusal
//
// refuse and admit are the front door's part of block_ip: the agent asks
// after an operating-system signal armed in the signed pack, and again when
// the operator's button lifts the block. The length of a refusal is fixed in
// the front door; the request carries only the address.
type Verb string

const (
	Unblock Verb = "unblock"
	Refuse  Verb = "refuse"
	Admit   Verb = "admit"
)

// EncodeRequest writes the request v for src.
func EncodeRequest(v Verb, src netip.Addr) ([]byte, error) {
	if v != Unblock && v != Refuse && v != Admit || !src.IsValid() || src.Zone() != "" {
		return nil, ErrDropped
	}
	return []byte(string(v) + " " + src.String() + "\n"), nil
}

// DecodeRequest reads one request: a verb of the list, one space, the
// address in the one spelling netip prints, and the newline.
func DecodeRequest(line []byte) (Verb, netip.Addr, error) {
	if len(line) > MaxRequest || !bytes.HasSuffix(line, []byte("\n")) {
		return "", netip.Addr{}, ErrDropped
	}
	for _, v := range []Verb{Unblock, Refuse, Admit} {
		text, ok := bytes.CutPrefix(line[:len(line)-1], []byte(string(v)+" "))
		if !ok {
			continue
		}
		src, err := netip.ParseAddr(string(text))
		if err != nil || src.Zone() != "" || src.String() != string(text) {
			return "", netip.Addr{}, ErrDropped
		}
		return v, src, nil
	}
	return "", netip.Addr{}, ErrDropped
}

// ReadRequest takes the one request from r. It never reads more than
// MaxRequest bytes, and bytes after the newline make the request invalid.
func ReadRequest(r io.Reader) (Verb, netip.Addr, error) {
	buf := make([]byte, 0, MaxRequest)
	for len(buf) < MaxRequest {
		n, err := r.Read(buf[len(buf):MaxRequest])
		buf = buf[:len(buf)+n]
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			if i != len(buf)-1 {
				return "", netip.Addr{}, ErrDropped
			}
			return DecodeRequest(buf)
		}
		if err != nil {
			break
		}
	}
	return "", netip.Addr{}, ErrDropped
}

// ServeRequest handles one connection of the entry. apply is called for a
// well-formed request only and reports whether it was applied; the answer is
// written only then.
func ServeRequest(conn io.ReadWriter, apply func(Verb, netip.Addr) bool) (Verb, netip.Addr, bool) {
	v, src, err := ReadRequest(conn)
	if err != nil || !apply(v, src) {
		return "", netip.Addr{}, false
	}
	io.WriteString(conn, Reply)
	return v, src, true
}

// AskFor sends the request v for src on a connection to the entry and waits
// for the answer.
func AskFor(conn io.ReadWriter, v Verb, src netip.Addr) error {
	req, err := EncodeRequest(v, src)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	reply := make([]byte, len(Reply))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != Reply {
		return errors.New("operator: the front door did not apply the request")
	}
	return nil
}

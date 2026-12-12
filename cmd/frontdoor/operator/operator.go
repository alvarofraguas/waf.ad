// Package operator is the one request of the front door's operator entry:
//
//	unblock <source address>\n
//
// which removes a reject_auth for that source. The entry is local and for
// root only: on Linux a unix socket in the front door's state directory, on
// Windows a named pipe whose DACL names SYSTEM. The front door answers
// "ok\n" after it removed the entry. Anything that is not exactly that
// request is dropped: nothing is done and nothing is answered.
//
// Both ends are here so the front door and the agent cannot disagree about
// the bytes.
//
// requests.go adds the address requests refuse and admit, and fixes.go the
// edge-fix requests (deny-path, strip-header, add-header, their removals,
// and list). The rule is the same for all of them: a closed list, one
// spelling, a bounded read, and no answer to anything else.
package operator

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
)

const (
	// SocketName is the socket's file name in the front door's state
	// directory.
	SocketName = "operator.sock"
	// MaxRequest bounds the request, newline included. The longest
	// address is 45 bytes.
	MaxRequest = 64
	// Reply is the whole answer to a request that was applied.
	Reply = "ok\n"

	verb = "unblock "
)

// ErrDropped is returned for anything that is not the one request.
var ErrDropped = errors.New("operator: not the unblock request")

// Encode writes the request for src.
func Encode(src netip.Addr) ([]byte, error) {
	if !src.IsValid() || src.Zone() != "" {
		return nil, ErrDropped
	}
	return []byte(verb + src.String() + "\n"), nil
}

// Decode reads one request: the verb, one space, the address in the one
// spelling netip prints, and the newline. No other spelling, no zone, no
// second field and no trailing byte is accepted.
func Decode(line []byte) (netip.Addr, error) {
	if len(line) > MaxRequest || !bytes.HasPrefix(line, []byte(verb)) || !bytes.HasSuffix(line, []byte("\n")) {
		return netip.Addr{}, ErrDropped
	}
	text := string(line[len(verb) : len(line)-1])
	src, err := netip.ParseAddr(text)
	if err != nil || src.Zone() != "" || src.String() != text {
		return netip.Addr{}, ErrDropped
	}
	return src, nil
}

// Read takes the one request from r. It never reads more than MaxRequest
// bytes, and bytes after the newline make the request invalid.
func Read(r io.Reader) (netip.Addr, error) {
	buf := make([]byte, 0, MaxRequest)
	for len(buf) < MaxRequest {
		n, err := r.Read(buf[len(buf):MaxRequest])
		buf = buf[:len(buf)+n]
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			if i != len(buf)-1 {
				return netip.Addr{}, ErrDropped
			}
			return Decode(buf)
		}
		if err != nil {
			break
		}
	}
	return netip.Addr{}, ErrDropped
}

// Serve handles one connection of the entry. It reports whether a request
// was applied; unblock is called for nothing else.
func Serve(conn io.ReadWriter, unblock func(netip.Addr)) (netip.Addr, bool) {
	src, err := Read(conn)
	if err != nil {
		return netip.Addr{}, false
	}
	unblock(src)
	io.WriteString(conn, Reply)
	return src, true
}

// Ask sends the request for src on a connection to the entry and waits for
// the answer.
func Ask(conn io.ReadWriter, src netip.Addr) error {
	req, err := Encode(src)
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

// PipeName is the Windows pipe of the front door whose state directory is
// stateDir. Each front door has its own state directory and so its own
// pipe; the agent knows the directory from the site's hit queue.
func PipeName(stateDir string) string {
	clean := strings.ToLower(strings.ReplaceAll(filepath.Clean(stateDir), "/", `\`))
	sum := sha256.Sum256([]byte(clean))
	return `\\.\pipe\wea-frontdoor-` + hex.EncodeToString(sum[:8])
}

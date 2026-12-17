package operator

import (
	"bytes"
	"errors"
	"io"
	"net/netip"
	"strings"

	"web-edge-agent/internal/frontdoor"
)

// The edge-fix requests of the entry (SPEC.md sections 11.1 and 12). The
// list is closed like the address requests:
//
//	deny-path <template>\n             refuse requests for that path
//	remove-deny-path <template>\n
//	strip-header <name>\n              remove that header from responses
//	remove-strip-header <name>\n
//	add-header <name> <value>\n        send that header on responses; name
//	                                   and value are from the closed list in
//	                                   internal/frontdoor
//	remove-add-header <name>\n
//	list\n                             the fixes in force
//	miss-path <family> <template>\n    record the shapes of what was
//	                                   forwarded to that path in the minutes
//	                                   before as proven misses of that rule
//	                                   family (SPEC.md section 6.11)
//
// A request is accepted in one spelling only, the one EncodeFix writes: a
// template in lower case, a stripped header name in lower case, an added
// header under the listed name and value. The answer is "ok\n"; for list it
// is one line per fix, written as the request that would add it, and then
// "ok\n". The fixes are kept in the front door's state file and are bounded
// there in number and size.
const (
	DenyPath          Verb = "deny-path"
	RemoveDenyPath    Verb = "remove-deny-path"
	StripHeader       Verb = "strip-header"
	RemoveStripHeader Verb = "remove-strip-header"
	AddHeader         Verb = "add-header"
	RemoveAddHeader   Verb = "remove-add-header"
	List              Verb = "list"
	Stats             Verb = "stats"
	MissPath          Verb = "miss-path"

	// MaxFixRequest bounds an edge-fix request, newline included. The
	// longest is "miss-path ", a rule family of 32 bytes, a space and a
	// template of frontdoor.MaxFixTemplate bytes: 300 bytes with the
	// newline (TestLongestRequestFits).
	MaxFixRequest = 320
	// MaxListReply bounds the answer to list.
	MaxListReply = frontdoor.MaxEdgeFixes*MaxFixRequest + len(Reply)
)

// fixVerbs maps each edge-fix verb to its kind and whether it removes.
var fixVerbs = map[Verb]struct {
	kind   string
	remove bool
}{
	DenyPath:          {frontdoor.FixDenyPath, false},
	RemoveDenyPath:    {frontdoor.FixDenyPath, true},
	StripHeader:       {frontdoor.FixStripHeader, false},
	RemoveStripHeader: {frontdoor.FixStripHeader, true},
	AddHeader:         {frontdoor.FixAddHeader, false},
	RemoveAddHeader:   {frontdoor.FixAddHeader, true},
}

// Removes reports whether v takes an edge fix out of force.
func (v Verb) Removes() bool { return fixVerbs[v].remove }

// Request is one request of the entry: an address request (Unblock, Refuse,
// Admit) with its Source, an edge-fix request with its Fix, or List.
type Request struct {
	Verb   Verb
	Source netip.Addr
	Fix    frontdoor.EdgeFix
	// Family is the rule family of a MissPath request; its path template
	// is Fix, a deny-path fix that is not put in force.
	Family string
	// StatsReply is set by the apply callback for a Stats request.
	StatsReply []byte
}

// EncodeFix writes the edge-fix request v. The fix is checked and written
// in its one spelling; for a removal only its kind and name are used.
func EncodeFix(v Verb, kind, arg, value string) ([]byte, error) {
	fv, ok := fixVerbs[v]
	if !ok || fv.kind != kind {
		return nil, ErrDropped
	}
	var fix frontdoor.EdgeFix
	var err error
	if fv.remove {
		fix, err = frontdoor.NewEdgeFixRemoval(kind, arg)
	} else {
		fix, err = frontdoor.NewEdgeFix(kind, arg, value)
	}
	if err != nil {
		return nil, ErrDropped
	}
	line := string(v) + " " + fix.Arg
	if fix.Value != "" {
		line += " " + fix.Value
	}
	if len(line)+1 > MaxFixRequest {
		return nil, ErrDropped
	}
	return []byte(line + "\n"), nil
}

// EncodeMissPath writes the miss-path request: a rule family (lower-case
// letters, digits, "_" and "-", at most 32) and a path template in the one
// spelling of a deny-path request.
func EncodeMissPath(family, template string) ([]byte, error) {
	fix, err := frontdoor.NewEdgeFix(frontdoor.FixDenyPath, template, "")
	if got, ok := frontdoor.MissFamily(family); err != nil || !ok || got != family {
		return nil, ErrDropped
	}
	line := string(MissPath) + " " + family + " " + fix.Arg + "\n"
	if len(line) > MaxFixRequest {
		return nil, ErrDropped
	}
	return []byte(line), nil
}

// EncodeAny writes any request of the entry.
func EncodeAny(r Request) ([]byte, error) {
	switch r.Verb {
	case Unblock, Refuse, Admit:
		return EncodeRequest(r.Verb, r.Source)
	case List:
		return []byte(string(List) + "\n"), nil
	case Stats:
		return []byte(string(Stats) + "\n"), nil
	case MissPath:
		return EncodeMissPath(r.Family, r.Fix.Arg)
	}
	return EncodeFix(r.Verb, r.Fix.Kind, r.Fix.Arg, r.Fix.Value)
}

// DecodeAny reads one request of the entry. An address request keeps its
// own bound, MaxRequest. An edge-fix request is accepted only when it is
// byte for byte what EncodeFix writes for the fix it names.
func DecodeAny(line []byte) (Request, error) {
	if len(line) > MaxFixRequest || !bytes.HasSuffix(line, []byte("\n")) {
		return Request{}, ErrDropped
	}
	text := string(line[:len(line)-1])
	if text == string(List) {
		return Request{Verb: List}, nil
	}
	if text == string(Stats) {
		return Request{Verb: Stats}, nil
	}
	word, rest, ok := strings.Cut(text, " ")
	if !ok {
		return Request{}, ErrDropped
	}
	v := Verb(word)
	switch v {
	case Unblock, Refuse, Admit:
		got, src, err := DecodeRequest(line)
		if err != nil {
			return Request{}, err
		}
		return Request{Verb: got, Source: src}, nil
	}
	if v == MissPath {
		family, template, _ := strings.Cut(rest, " ")
		fix, err := frontdoor.NewEdgeFix(frontdoor.FixDenyPath, template, "")
		if err != nil {
			return Request{}, ErrDropped
		}
		if again, err := EncodeMissPath(family, fix.Arg); err != nil || !bytes.Equal(again, line) {
			return Request{}, ErrDropped
		}
		return Request{Verb: MissPath, Family: family, Fix: fix}, nil
	}
	fv, ok := fixVerbs[v]
	if !ok {
		return Request{}, ErrDropped
	}
	arg, value := rest, ""
	if v == AddHeader {
		arg, value, _ = strings.Cut(rest, " ")
	}
	var fix frontdoor.EdgeFix
	var err error
	if fv.remove {
		fix, err = frontdoor.NewEdgeFixRemoval(fv.kind, arg)
	} else {
		fix, err = frontdoor.NewEdgeFix(fv.kind, arg, value)
	}
	if err != nil {
		return Request{}, ErrDropped
	}
	if again, err := EncodeFix(v, fix.Kind, fix.Arg, fix.Value); err != nil || !bytes.Equal(again, line) {
		return Request{}, ErrDropped
	}
	return Request{Verb: v, Fix: fix}, nil
}

// ReadAny takes the one request from r. It never reads more than
// MaxFixRequest bytes, and bytes after the newline make the request invalid.
func ReadAny(r io.Reader) (Request, error) {
	buf := make([]byte, 0, MaxFixRequest)
	for len(buf) < MaxFixRequest {
		n, err := r.Read(buf[len(buf):MaxFixRequest])
		buf = buf[:len(buf)+n]
		if i := bytes.IndexByte(buf, '\n'); i >= 0 {
			if i != len(buf)-1 {
				return Request{}, ErrDropped
			}
			return DecodeAny(buf)
		}
		if err != nil {
			break
		}
	}
	return Request{}, ErrDropped
}

// ServeAny handles one connection of the entry. apply is called for a
// well-formed request only and reports whether it was applied; the answer is
// written only then. For List, apply returns the fixes in force. For Stats,
// apply sets req.StatsReply to the JSON payload.
func ServeAny(conn io.ReadWriter, apply func(*Request) ([]frontdoor.EdgeFix, bool)) (Request, bool) {
	req, err := ReadAny(conn)
	if err != nil {
		return Request{}, false
	}
	fixes, ok := apply(&req)
	if !ok {
		return Request{}, false
	}
	var out []byte
	switch req.Verb {
	case List:
		for _, f := range fixes {
			line, err := EncodeFix(Verb(f.Kind), f.Kind, f.Arg, f.Value)
			if err != nil || len(out)+len(line)+len(Reply) > MaxListReply {
				return Request{}, false
			}
			out = append(out, line...)
		}
	case Stats:
		out = req.StatsReply
	}
	conn.Write(append(out, Reply...))
	return req, true
}

var errNotApplied = errors.New("operator: the front door did not apply the request")

// AskMissPath sends the miss-path request on a connection to the entry and
// waits for the answer.
func AskMissPath(conn io.ReadWriter, family, template string) error {
	req, err := EncodeMissPath(family, template)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	reply := make([]byte, len(Reply))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != Reply {
		return errNotApplied
	}
	return nil
}

// AskFix sends the edge-fix request v on a connection to the entry and waits
// for the answer.
func AskFix(conn io.ReadWriter, v Verb, kind, arg, value string) error {
	req, err := EncodeFix(v, kind, arg, value)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return err
	}
	reply := make([]byte, len(Reply))
	if _, err := io.ReadFull(conn, reply); err != nil || string(reply) != Reply {
		return errNotApplied
	}
	return nil
}

// AskList asks the entry for the fixes in force. The answer is read up to
// its bound and every line is checked like a request.
func AskList(conn io.ReadWriter) ([]frontdoor.EdgeFix, error) {
	if _, err := conn.Write([]byte(string(List) + "\n")); err != nil {
		return nil, err
	}
	var buf []byte
	chunk := make([]byte, 512)
	for !bytes.HasSuffix(buf, []byte("\n"+Reply)) && string(buf) != Reply {
		n, err := conn.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if len(buf) > MaxListReply {
			return nil, errNotApplied
		}
		if err != nil {
			if bytes.HasSuffix(buf, []byte("\n"+Reply)) || string(buf) == Reply {
				break
			}
			return nil, errNotApplied
		}
	}
	var fixes []frontdoor.EdgeFix
	lines := bytes.SplitAfter(buf[:len(buf)-len(Reply)], []byte("\n"))
	for _, line := range lines {
		if len(line) == 0 {
			continue
		}
		req, err := DecodeAny(line)
		if err != nil || req.Verb.Removes() || req.Fix.Kind == "" || len(fixes) >= frontdoor.MaxEdgeFixes {
			return nil, errNotApplied
		}
		fixes = append(fixes, req.Fix)
	}
	return fixes, nil
}
